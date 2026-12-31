//! Fixtures for the GitHub token pages, and the pages they make for the checks
//! that render every page and for the screenshots.

use maud::Html;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{
    AutomaticCaller, AutomaticRequest, GithubTokenAccess, GrantRepository, GrantScope,
};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, CreateRequest, GrantAccess, Window};

use super::{NOW, active, agent, approve, fingerprint, goal, grants, history, id, idle, pending};
use crate::policy::GithubTokenPolicy;
use crate::requests::automatic::{GithubScope, RuleTarget};
use crate::requests::{
    Destination, GithubPending, HistoryEntry, InstallationCheck, LinkHosts, PendingEntry,
    ReplacedGrant, Resolution, ScopedRepository, StoredPermissions, Unused,
};

pub(super) const REPO: &str = "example-owner/example-repo";
pub(super) const TAP: &str = "example-owner/homebrew-tap";
pub(super) const LONG: &str =
    "example-owner/a-repository-with-a-rather-long-name-for-narrow-screens";

pub(super) fn name(text: &str) -> RepoName {
    RepoName::try_from(text.to_owned()).unwrap()
}

pub(super) fn access(names: &[&str], automatic: Option<AutomaticRequest>) -> GithubTokenAccess {
    GithubTokenAccess::new(names.iter().map(|n| name(n)).collect(), automatic, None).unwrap()
}

pub(super) fn github_token_request_for(access: GithubTokenAccess) -> CreateRequest {
    CreateRequest {
        goal: goal("Push the fix and open a pull request"),
        access: Access::GithubToken(access),
        window: Window::D30,
        session: None,
        link: None,
    }
}

fn github_token_request() -> CreateRequest {
    github_token_request_for(access(&[REPO], None))
}

pub(super) fn github_token_policy() -> GithubTokenPolicy {
    GithubTokenPolicy {
        app_id: "123456".to_owned(),
        installation_id: 7_654_321,
    }
}

pub(super) fn scoped(id: u64, text: &str, renamed_from: Option<&str>) -> ScopedRepository {
    ScopedRepository {
        id,
        name: name(text),
        renamed_from: renamed_from.map(name),
    }
}

pub(super) fn resolved(list: Vec<ScopedRepository>) -> GithubPending {
    GithubPending {
        resolution: Resolution::Resolved(list),
        replaces: Vec::new(),
        also_live: Vec::new(),
        permissions: StoredPermissions::legacy(),
        extras: None,
        left_out: crate::requests::LeftOut::default(),
        not_allowed: Vec::new(),
        installation: InstallationCheck::Holds,
        accepts_partial: true,
    }
}

/// The legacy set and `checks:read`: wider than what a grant of 0.14 holds.
pub(super) fn with_checks() -> PermissionSet {
    PermissionSet::parse("checks:read,contents:write,issues:write,pull_requests:write").unwrap()
}

/// The single-repository page of a request holding `permissions`, which the
/// installation `installation`.
pub(super) fn permissions_view(
    permissions: PermissionSet,
    installation: InstallationCheck,
) -> crate::requests::PendingView {
    let mut github = resolved(vec![scoped(1001, REPO, None)]);
    github.permissions = StoredPermissions {
        full: permissions,
        beyond_default: Vec::new(),
        left_out_before: Vec::new(),
    };
    github.installation = installation;
    github_view(access(&[REPO], None), Some(github))
}

pub(super) fn replaced(grant: u8, list: &[(u64, &str)]) -> ReplacedGrant {
    ReplacedGrant {
        permissions: PermissionSet::legacy(),
        extras: Vec::new(),
        left_out_repositories: Vec::new(),
        left_out: Vec::new(),
        not_after: NOW + 3_600,
        scheduled: false,
        grant_id: id(grant),
        scope: GrantScope::repositories(
            list.iter()
                .map(|(id, text)| GrantRepository {
                    name: name(text),
                    id: *id,
                })
                .collect(),
        )
        .unwrap(),
    }
}

/// The approval page of a GitHub token request, as `view.github` says.
pub(super) fn github_view(
    access: GithubTokenAccess,
    github: Option<GithubPending>,
) -> crate::requests::PendingView {
    let mut view = pending(
        agent("build-agent"),
        github_token_request_for(access),
        Destination::GithubToken(github_token_policy()),
    );
    view.github = github;
    view
}

pub(super) fn page(view: &crate::requests::PendingView) -> String {
    approve(view, &LinkHosts::default(), NOW).into_string()
}

/// Three repositories, one with a long name.
pub(super) fn multi_view() -> crate::requests::PendingView {
    github_view(
        access(&[REPO, TAP, LONG], None),
        Some(resolved(vec![
            scoped(1001, REPO, None),
            scoped(1002, TAP, None),
            scoped(1004, LONG, None),
        ])),
    )
}

/// The App cannot reach the repository.
pub(super) fn unreachable_view() -> crate::requests::PendingView {
    github_view(
        access(&[REPO, TAP], None),
        Some(GithubPending {
            resolution: Resolution::NotAccessible,
            replaces: Vec::new(),
            also_live: Vec::new(),
            permissions: StoredPermissions::legacy(),
            extras: None,
            left_out: crate::requests::LeftOut::default(),
            not_allowed: Vec::new(),
            installation: InstallationCheck::Holds,
            accepts_partial: true,
        }),
    )
}

/// Approving ends a grant for the same repository under another id (it was deleted
/// and recreated under the name, so only the name overlaps), one for a different
/// repository that shares the tap, and a legacy one.
pub(super) fn replaces_view() -> crate::requests::PendingView {
    replaces_view_with(3)
}

/// The same, with only the first `n` of the replaced grants.
pub(super) fn replaces_view_with(n: usize) -> crate::requests::PendingView {
    github_view(
        access(&[REPO, TAP], None),
        Some(GithubPending {
            resolution: Resolution::Resolved(vec![
                scoped(1003, REPO, None),
                scoped(1002, TAP, None),
            ]),
            also_live: Vec::new(),
            replaces: vec![
                replaced(11, &[(1001, REPO)]),
                ReplacedGrant {
                    permissions: PermissionSet::parse("contents:read").unwrap(),
                    ..replaced(12, &[(1002, TAP), (1005, LONG)])
                },
                ReplacedGrant {
                    scope: GrantScope::Legacy,
                    ..replaced(13, &[(1001, REPO)])
                },
            ]
            .into_iter()
            .take(n)
            .collect(),
            permissions: StoredPermissions::legacy(),
            extras: None,
            left_out: crate::requests::LeftOut::default(),
            not_allowed: Vec::new(),
            installation: InstallationCheck::Holds,
            accepts_partial: true,
        }),
    )
}

/// The extras of a grant approved with `text`, as the broker lists them.
fn extras_of(text: &str) -> Vec<Permission> {
    PermissionSet::parse(text)
        .unwrap()
        .extras_beyond(&PermissionSet::metadata_only())
        .iter()
        .collect()
}

/// A request that replaces nothing, while the agent holds an everyday grant on
/// `REPO` and `TAP`, one with the extra `actions:write` on `REPO` and `LONG`, and one
/// with the sensitive extra `workflows:write` on `REPO`, which all stay.
pub(super) fn also_live_view() -> crate::requests::PendingView {
    let mut github = resolved(vec![scoped(1001, REPO, None)]);
    github.also_live = vec![
        ReplacedGrant {
            permissions: PermissionSet::parse("contents:write,pull_requests:write").unwrap(),
            not_after: NOW + 26 * 86_400,
            ..replaced(21, &[(1001, REPO), (1002, TAP)])
        },
        ReplacedGrant {
            permissions: PermissionSet::parse("actions:write,contents:write").unwrap(),
            extras: extras_of("actions:write"),
            ..replaced(22, &[(1001, REPO), (1005, LONG)])
        },
        ReplacedGrant {
            permissions: PermissionSet::parse("contents:write,workflows:write").unwrap(),
            extras: extras_of("workflows:write"),
            not_after: NOW + 1_800,
            ..replaced(23, &[(1001, REPO)])
        },
    ];
    github_view(access(&[REPO], None), Some(github))
}

/// The approval page of a request for `REPO` with the extras `extras` (written form,
/// with `metadata:read`) on top of the legacy default. A request for 30 days, as an
/// agent's usual one, or 30 minutes when an extra is sensitive.
pub(super) fn extras_view(extras: &str) -> crate::requests::PendingView {
    let extras = PermissionSet::parse(extras).unwrap();
    let default = PermissionSet::legacy();
    let full = default.union(&extras);
    let beyond_default = full.extras_beyond(&default).iter().collect();
    let mut github = resolved(vec![scoped(1001, REPO, None)]);
    github.permissions = StoredPermissions {
        full,
        beyond_default,
        left_out_before: Vec::new(),
    };
    let access = GithubTokenAccess::new(vec![name(REPO)], None, Some(extras)).unwrap();
    let sensitive = access.has_sensitive_extra();
    let mut view = github_view(access, Some(github));
    if sensitive {
        view.request.window = Window::M30;
    }
    view
}

/// The longest request an agent can file for a sensitive permission: ten repositories, and
/// ordinary extras that sort before it. It also ends a grant.
pub(super) fn sensitive_many_view() -> crate::requests::PendingView {
    over_ten_repositories(
        "actions:read,checks:read,deployments:write,packages:write,workflows:write",
    )
}

/// [`sensitive_many_view`] with ten sensitive permissions, those that sort first by name
/// among the weakest.
pub(super) fn sensitive_ten_view() -> crate::requests::PendingView {
    over_ten_repositories(
        "actions_variables:read,administration:write,dependabot_secrets:read,\
         environments:write,organization_events:read,organization_plan:read,\
         organization_projects:admin,repository_hooks:write,secrets:write,workflows:write",
    )
}

/// A request for `extras` on ten repositories that also ends a grant.
fn over_ten_repositories(extras: &str) -> crate::requests::PendingView {
    let mut view = extras_view(extras);
    let repositories: Vec<_> = (0..10)
        .map(|n| scoped(2001 + n, &format!("example-owner/service-{n}"), None))
        .collect();
    let Access::GithubToken(asked) = &mut view.request.access else {
        panic!("expected a GitHub request");
    };
    asked.repositories = repositories.iter().map(|r| r.name.clone()).collect();
    let github = view.github.as_mut().unwrap();
    github.replaces = vec![replaced(11, &[(2001, "example-owner/service-0")])];
    github.resolution = Resolution::Resolved(repositories);
    view
}

/// The review of the rule that approves `view` from now on.
pub(super) fn review_of(view: &crate::requests::PendingView) -> Html {
    let github = view.github.as_ref().unwrap();
    let Access::GithubToken(asked) = &view.request.access else {
        panic!("expected a GitHub request");
    };
    let (_, mut plan) = crate::requests::automatic::page_fixture();
    plan.scopes[0].target = RuleTarget::Github(GithubScope {
        scheduled: None,
        repositories: github.resolution.scope().unwrap().list().to_vec(),
        app_digest: "1".repeat(64),
        permissions: github.permissions.full.clone(),
        extras: asked.extra_permissions.clone(),
    });
    let approval = Some((Window::M30, view, "example-approval-token"));
    super::super::automatic::review(&plan, "reviewed", "{}", approval)
}

/// A request for an extra the owner's allowlist no longer holds.
fn not_allowed_view() -> crate::requests::PendingView {
    let mut view = extras_view("checks:read,metadata:read");
    view.github.as_mut().unwrap().not_allowed = vec!["checks:read".parse().unwrap()];
    view
}

/// A tool asked, from a directory.
pub(super) fn automatic_view(dir: Option<&str>) -> crate::requests::PendingView {
    github_view(
        access(
            &[REPO],
            Some(AutomaticRequest {
                by: AutomaticCaller::GitCredential,
                dir: dir.map(str::to_owned),
            }),
        ),
        Some(resolved(vec![scoped(1001, REPO, None)])),
    )
}

/// An active GitHub token grant of `scope`.
pub(super) fn github_grant(n: u8, scope: GrantScope) -> crate::requests::ActiveGrant {
    grant_with_extras(n, scope, None)
}

/// An active GitHub token grant of `scope` that was asked for `extras` (written form).
pub(super) fn grant_with_extras(
    n: u8,
    scope: GrantScope,
    extras: Option<&str>,
) -> crate::requests::ActiveGrant {
    let extras = extras.map(|e| PermissionSet::parse(e).unwrap());
    let sensitive = extras
        .as_ref()
        .is_some_and(|e| e.iter().any(|p| p.is_sensitive()));
    let full = extras
        .as_ref()
        .map_or_else(PermissionSet::legacy, |e| PermissionSet::legacy().union(e));
    let mut grant = active(
        n,
        github_token_request(),
        GrantAccess::GithubToken(github_token_policy().grant(scope, full, extras)),
    );
    // A grant with a sensitive permission lasts at most an hour, and this one has
    // 40 minutes left.
    grant.not_after = NOW + if sensitive { 40 * 60 } else { 26 * 86_400 };
    grant
}

/// A grant of the given repositories (id, name).
pub(super) fn scope_of(list: &[(u64, &str)]) -> GrantScope {
    GrantScope::repositories(
        list.iter()
            .map(|(id, text)| GrantRepository {
                name: name(text),
                id: *id,
            })
            .collect(),
    )
    .unwrap()
}

/// The pending list with one GitHub token request for `names`, whose policy was
/// readable when `readable` and not otherwise.
pub(super) fn pending_page(names: &[&str], readable: bool) -> String {
    let entry = PendingEntry {
        id: id(10),
        agent: agent("build-agent"),
        fingerprint: fingerprint(10),
        request: github_token_request_for(access(names, None)),
        destination: readable.then(|| Destination::GithubToken(github_token_policy())),
        expires_at: NOW + 240,
        is_left: false,
    };
    super::super::pending(&[entry], &LinkHosts::default(), NOW).into_string()
}

/// The history page with one GitHub token request for `names`.
pub(super) fn history_page(names: &[&str]) -> String {
    history(&[history_entry(names)], &LinkHosts::default()).into_string()
}

fn history_entry(names: &[&str]) -> HistoryEntry {
    HistoryEntry {
        id: id(10),
        agent: agent("build-agent"),
        fingerprint: fingerprint(10),
        request: github_token_request_for(access(names, None)),
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: Some(2_592_000),
        details: crate::requests::history::Details::default(),
    }
}

/// A grant that ended because its agent left it unused for 14 days.
fn unused_entry() -> HistoryEntry {
    let mut entry = history_entry(&[REPO]);
    entry.id = id(11);
    entry.status = "revoked".to_owned();
    entry.created_at = NOW - 20 * 86_400;
    entry.details = crate::requests::history::Details {
        grant: Some(id(12)),
        grant_expires: Some(NOW + 10 * 86_400),
        revoked_at: Some(NOW - 3_600),
        revoked_by: Some(crate::requests::UNUSED.to_owned()),
        unused_secs: Some(14 * 86_400),
        ..Default::default()
    };
    entry
}

/// The pages of a GitHub token grant.
pub(super) fn github_token_pages() -> Vec<(&'static str, Html)> {
    let legacy = vec![github_grant(10, GrantScope::Legacy)];
    let unused: Vec<_> = [(13, 9, 5 * 86_400), (14, 13, 3600)]
        .map(|(n, days, left)| {
            let mut grant = github_grant(n, scope_of(&[(1001, REPO)]));
            grant.unused = Some(Unused {
                days,
                ends_in: Some(left),
            });
            grant
        })
        .into();
    let multi = vec![github_grant(
        11,
        scope_of(&[(1001, REPO), (1002, TAP), (1004, LONG)]),
    )];
    let pending_list = vec![PendingEntry {
        id: id(10),
        agent: agent("build-agent"),
        fingerprint: fingerprint(10),
        request: github_token_request(),
        destination: Some(Destination::GithubToken(github_token_policy())),
        expires_at: NOW + 240,
        is_left: false,
    }];
    let single = github_view(
        access(&[REPO], None),
        Some(resolved(vec![scoped(1001, REPO, None)])),
    );
    let lnk = LinkHosts::default();
    vec![
        ("approve-github-token", approve(&single, &lnk, NOW)),
        (
            "approve-github-token-multi",
            approve(&multi_view(), &lnk, NOW),
        ),
        (
            "approve-github-token-unreachable",
            approve(&unreachable_view(), &lnk, NOW),
        ),
        (
            "approve-github-token-replaces",
            approve(&replaces_view(), &lnk, NOW),
        ),
        (
            "approve-github-token-also-live",
            approve(&also_live_view(), &lnk, NOW),
        ),
        (
            "approve-github-token-permissions",
            approve(
                &permissions_view(with_checks(), InstallationCheck::Holds),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-app-lacks",
            approve(
                &permissions_view(
                    with_checks(),
                    InstallationCheck::Missing(vec!["checks:read".parse().unwrap()]),
                ),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-unreadable",
            approve(
                &permissions_view(with_checks(), InstallationCheck::Unreadable),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-automatic",
            approve(&automatic_view(Some("/work/example-repo")), &lnk, NOW),
        ),
        (
            "pending-github-token",
            super::super::pending(&pending_list, &lnk, NOW),
        ),
        (
            "grants-github-token-multi",
            grants(&multi, &idle(&multi), &lnk, NOW, 0),
        ),
        (
            "grants-github-token-legacy",
            grants(&legacy, &idle(&legacy), &lnk, NOW, 0),
        ),
        (
            "grants-github-token-unused",
            grants(&unused, &idle(&unused), &lnk, NOW, 0),
        ),
        (
            "history-github-token",
            history(&[history_entry(&[REPO, TAP]), unused_entry()], &lnk),
        ),
    ]
}

/// The pages of a GitHub token request or grant with extra permissions.
pub(super) fn github_extras_pages() -> Vec<(&'static str, Html)> {
    let with_extras = vec![grant_with_extras(
        12,
        scope_of(&[(1001, REPO)]),
        Some("checks:read,deployments:write,metadata:read,workflows:write"),
    )];
    let lnk = LinkHosts::default();
    vec![
        (
            "approve-github-token-extras",
            approve(
                &extras_view("actions:read,checks:read,deployments:write,metadata:read"),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-sensitive",
            approve(
                &extras_view("checks:read,metadata:read,secrets:read,workflows:write"),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-sensitive-many",
            approve(&sensitive_many_view(), &lnk, NOW),
        ),
        (
            "automatic-review-sensitive-many",
            review_of(&sensitive_many_view()),
        ),
        (
            "approve-github-token-sensitive-ten",
            approve(&sensitive_ten_view(), &lnk, NOW),
        ),
        (
            "automatic-review-sensitive-ten",
            review_of(&sensitive_ten_view()),
        ),
        (
            "approve-github-token-unknown",
            approve(
                &extras_view("checks:read,new_repository_feature:write"),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-sensitive-default",
            approve(
                &permissions_view(
                    PermissionSet::parse("contents:write,pull_requests:write,workflows:write")
                        .unwrap(),
                    InstallationCheck::Holds,
                ),
                &lnk,
                NOW,
            ),
        ),
        (
            "approve-github-token-extra-not-allowed",
            approve(&not_allowed_view(), &lnk, NOW),
        ),
        (
            "grants-github-token-extras",
            grants(&with_extras, &idle(&with_extras), &lnk, NOW, 0),
        ),
    ]
}
