use warden_broker_proto::Id;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::GrantRepository;
use warden_broker_proto::release::RepoName;

use super::{GithubPending, ReplacedGrant, Resolution, ScopedRepository};
use crate::requests::LeftOut;
use crate::requests::github_permissions::{InstallationCheck, StoredPermissions};

const APP: &str = "ab";

fn repo(name: &str) -> RepoName {
    RepoName::try_from(name.to_owned()).unwrap()
}

fn pending(permissions: StoredPermissions, replaces: Vec<ReplacedGrant>) -> GithubPending {
    GithubPending {
        resolution: Resolution::Resolved(vec![ScopedRepository {
            id: 1001,
            name: repo("Example-Owner/Example-Repo"),
            renamed_from: None,
        }]),
        replaces,
        also_live: Vec::new(),
        permissions,
        extras: None,
        left_out: LeftOut::default(),
        not_allowed: Vec::new(),
        installation: InstallationCheck::Holds,
        accepts_partial: true,
    }
}

fn live(grant_id: Id) -> ReplacedGrant {
    ReplacedGrant {
        grant_id,
        scope: warden_broker_proto::github_token::GrantScope::Legacy,
        permissions: PermissionSet::legacy(),
        extras: Vec::new(),
        left_out_repositories: Vec::new(),
        left_out: Vec::new(),
        not_after: 0,
        scheduled: false,
    }
}

/// The approval binds the version, then each part behind its length: a page digest from
/// before what was left out was bound (v2) can never match.
#[test]
fn digest_input_is_v3_and_binds_every_part_behind_its_length() {
    let replaced: Id = "0123456789abcdef0123456789abcdef".parse().unwrap();
    let mut view = pending(StoredPermissions::legacy(), vec![live(replaced)]);
    view.left_out = LeftOut {
        repositories: vec![GrantRepository {
            name: repo("example-owner/other"),
            id: 1002,
        }],
        permissions: vec!["checks:read".parse().unwrap()],
    };
    assert_eq!(
        view.digest_input(APP),
        "warden github-token scope v3\0\
         2:ab\
         35:4:100126:example-owner/example-repo\
         61:contents:write,issues:write,metadata:read,pull_requests:write\
         4:none\
         6:4:1002\
         14:11:checks:read\
         35:32:0123456789abcdef0123456789abcdef"
    );
}

/// Each part alone changes the digest, and so does the App.
#[test]
fn digest_changes_with_each_part() {
    let base = pending(StoredPermissions::legacy(), Vec::new());
    let change = |edit: &dyn Fn(&mut GithubPending)| {
        let mut changed = base.clone();
        edit(&mut changed);
        changed.digest(APP)
    };
    let left_out_repository = |id: u64| GrantRepository {
        name: repo("example-owner/other"),
        id,
    };
    let checks: Permission = "checks:read".parse().unwrap();
    let digests = [
        base.digest(APP),
        base.digest("cd"),
        change(&|view| {
            view.resolution = Resolution::Resolved(vec![ScopedRepository {
                id: 1002,
                name: repo("Example-Owner/Example-Repo"),
                renamed_from: None,
            }]);
        }),
        change(&|view| {
            view.resolution = Resolution::Resolved(vec![ScopedRepository {
                id: 1001,
                name: repo("Example-Owner/Renamed"),
                renamed_from: None,
            }]);
        }),
        change(&|view| view.resolution = Resolution::NotAccessible),
        change(&|view| {
            view.permissions.full = PermissionSet::parse("checks:read,contents:write").unwrap();
        }),
        change(&|view| view.extras = Some(PermissionSet::parse("issues:write").unwrap())),
        change(&|view| view.left_out.repositories = vec![left_out_repository(1002)]),
        change(&|view| view.left_out.repositories = vec![left_out_repository(1003)]),
        change(&|view| view.left_out.permissions = vec![checks.clone()]),
        change(&|view| view.replaces = vec![live(Id::random())]),
    ];
    let different: std::collections::BTreeSet<&String> = digests.iter().collect();
    assert_eq!(different.len(), digests.len(), "{digests:?}");
}

/// The other live grants are shown, never bound: an approval goes through when one
/// of them ends or another appears between the page and the passkey.
#[test]
fn digest_input_leaves_out_the_grants_that_stay() {
    let bare = pending(StoredPermissions::legacy(), Vec::new());
    let mut shown = bare.clone();
    shown.also_live = vec![ReplacedGrant {
        permissions: PermissionSet::parse("contents:write,workflows:write").unwrap(),
        ..live(Id::random())
    }];
    assert_eq!(bare.digest_input(APP), shown.digest_input(APP));
    assert_eq!(bare.digest(APP), shown.digest(APP));
}
