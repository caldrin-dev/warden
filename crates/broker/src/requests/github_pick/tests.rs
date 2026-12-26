use warden_broker_proto::Id;
use warden_broker_proto::github_permissions::{GrantedPermissions, PermissionSet};
use warden_broker_proto::github_token::{GithubTokenGrant, GrantRepository, GrantScope};

use super::{Candidate, Pick, pick};

const EVERYDAY: &str = "contents:write,pull_requests:write";
const SENSITIVE: &str = "contents:write,pull_requests:write,workflows:write";

fn set(text: &str) -> PermissionSet {
    PermissionSet::parse(text).unwrap()
}

fn id(n: u8) -> Id {
    format!("{n:032x}").parse().unwrap()
}

/// A candidate `n` holding `permissions` with `extras`, ending at `not_after`. All were
/// approved together.
fn candidate(n: u8, permissions: &str, extras: Option<&str>, not_after: i64) -> Candidate {
    approved_at(0, n, permissions, extras, not_after)
}

fn approved_at(
    not_before: i64,
    n: u8,
    permissions: &str,
    extras: Option<&str>,
    not_after: i64,
) -> Candidate {
    let repository = GrantRepository {
        name: "example-owner/example-repo".to_owned().try_into().unwrap(),
        id: 1001,
    };
    let grant = GithubTokenGrant {
        scheduled: None,
        app_id: "12345".to_owned(),
        installation_id: 67890,
        digest: "00".repeat(32),
        repositories: GrantScope::repositories(vec![repository.clone()]).unwrap(),
        permissions: GrantedPermissions::from(&set(permissions)),
        extra_permissions: extras.map(|e| GrantedPermissions::from(&set(e))),
    };
    Candidate::new(id(n), grant, repository, 86_400, (not_before, not_after)).unwrap()
}

fn picked(found: &Pick<'_>) -> Id {
    match found {
        Pick::One(candidate) => candidate.grant_id.clone(),
        Pick::None => panic!("nothing picked"),
        Pick::Ambiguous(first) => panic!("ambiguous, first {first:?}"),
    }
}

#[test]
fn no_candidate_is_none() {
    assert!(matches!(pick(&[], None), Pick::None));
    assert!(matches!(pick(&[], Some(&set("contents:read"))), Pick::None));
}

#[test]
fn no_wanted_picks_a_grant_that_holds_all_of_another_even_an_older_one() {
    for (wide_at, everyday_at) in [(10, 20), (20, 10)] {
        let candidates = [
            approved_at(everyday_at, 1, EVERYDAY, None, 900),
            approved_at(wide_at, 2, SENSITIVE, Some("workflows:write"), 100),
        ];
        assert_eq!(picked(&pick(&candidates, None)), id(2));
    }
}

#[test]
fn no_wanted_picks_the_newest_of_grants_that_each_hold_something_else() {
    let checks = "checks:read,contents:write,pull_requests:write";
    for (sensitive_at, checks_at, newest) in [(10, 20, 2), (20, 10, 1), (10, 10, 1)] {
        let candidates = [
            approved_at(checks_at, 2, checks, Some("checks:read"), 100),
            approved_at(sensitive_at, 1, SENSITIVE, Some("workflows:write"), 100),
            approved_at(30, 3, EVERYDAY, None, 100),
        ];
        assert_eq!(picked(&pick(&candidates, None)), id(newest));
    }
    // The same permissions with other extras, as after a wider default: the newest too.
    let same = [
        approved_at(20, 1, SENSITIVE, None, 100),
        approved_at(10, 2, SENSITIVE, Some("workflows:write"), 100),
    ];
    assert_eq!(picked(&pick(&same, None)), id(1));
}

/// One that the owner cut down comes last, however new, unless it holds all of the others.
#[test]
fn no_wanted_picks_a_whole_grant_before_one_cut_down() {
    let checks = "checks:read,contents:write";
    for (part_at, whole_at) in [(10, 20), (20, 10)] {
        let mut part = approved_at(part_at, 1, checks, Some("checks:read"), 100);
        part.trimmed = true;
        let whole = approved_at(whole_at, 2, EVERYDAY, None, 100);
        assert_eq!(picked(&pick(&[part.clone(), whole], None)), id(2));
        assert_eq!(picked(&pick(&[part.clone()], None)), id(1));
        let less = approved_at(whole_at, 3, "contents:write", None, 100);
        assert_eq!(picked(&pick(&[less, part], None)), id(1));
    }
}

/// A grant can lack `contents:write` though nothing was left out: the default had none.
#[test]
fn no_wanted_picks_a_grant_that_can_push_first() {
    let reads = "checks:read,contents:read";
    for (reads_at, push_at) in [(10, 20), (20, 10)] {
        let reads = approved_at(reads_at, 1, reads, Some("checks:read"), 100);
        let mut push = approved_at(push_at, 2, EVERYDAY, None, 100);
        assert_eq!(
            picked(&pick(&[reads.clone(), push.clone()], None)),
            id(2),
            "{reads_at}"
        );
        push.trimmed = true;
        assert_eq!(picked(&pick(&[reads, push], None)), id(2), "{reads_at}");
    }
}

#[test]
fn sensitive_grant_only_when_wanted_needs_it() {
    // The sensitive grant ends sooner and comes first: neither changes the pick.
    let candidates = [
        candidate(1, SENSITIVE, Some("workflows:write"), 100),
        candidate(2, EVERYDAY, None, 200),
    ];
    assert_eq!(
        picked(&pick(&candidates, Some(&set("contents:write")))),
        id(2)
    );
    assert_eq!(
        picked(&pick(
            &candidates,
            Some(&set("contents:write,workflows:write"))
        )),
        id(1)
    );
}

#[test]
fn no_sensitive_comes_before_fewer_permissions() {
    let candidates = [
        candidate(1, "workflows:write", Some("workflows:write"), 100),
        candidate(
            2,
            "actions:write,contents:write,issues:write",
            Some("actions:write"),
            100,
        ),
    ];
    let metadata = PermissionSet::metadata_only();
    assert_eq!(picked(&pick(&candidates, Some(&metadata))), id(2));
}

#[test]
fn fewest_permissions_then_soonest_end_then_id() {
    // Fewest permissions first, whatever the ends.
    let fewer = [
        candidate(
            1,
            "actions:write,contents:write",
            Some("actions:write"),
            100,
        ),
        candidate(2, "contents:write", None, 900),
    ];
    assert_eq!(picked(&pick(&fewer, Some(&set("contents:write")))), id(2));
    // As many: the one ending soonest.
    let sooner = [
        candidate(
            1,
            "actions:write,contents:write",
            Some("actions:write"),
            900,
        ),
        candidate(2, "contents:write,issues:write", Some("issues:write"), 100),
    ];
    assert_eq!(picked(&pick(&sooner, Some(&set("contents:write")))), id(2));
    // As many, ending together: the smaller id, in either order.
    let tied = [
        candidate(
            2,
            "actions:write,contents:write",
            Some("actions:write"),
            100,
        ),
        candidate(1, "contents:write,issues:write", Some("issues:write"), 100),
    ];
    assert_eq!(picked(&pick(&tied, Some(&set("contents:write")))), id(1));
    let reversed = [tied[1].clone(), tied[0].clone()];
    assert_eq!(
        picked(&pick(&reversed, Some(&set("contents:write")))),
        id(1)
    );
}

#[test]
fn equal_sets_are_ambiguous() {
    // Equal extras, absent counting as none, even with other full sets.
    let candidates = [
        candidate(1, EVERYDAY, None, 100),
        candidate(2, "contents:write", None, 200),
        candidate(3, SENSITIVE, Some("workflows:write"), 300),
    ];
    assert!(matches!(pick(&candidates, None), Pick::Ambiguous(first) if first == id(1)));
    assert!(matches!(
        pick(&candidates, Some(&set("workflows:write"))),
        Pick::Ambiguous(first) if first == id(1)
    ));
    let extras = [
        candidate(1, SENSITIVE, Some("workflows:write"), 100),
        candidate(2, SENSITIVE, Some("workflows:write"), 200),
    ];
    assert!(matches!(pick(&extras, None), Pick::Ambiguous(first) if first == id(1)));
}

#[test]
fn no_holder_falls_back_to_all_candidates() {
    let candidates = [
        candidate(1, SENSITIVE, Some("workflows:write"), 100),
        candidate(2, EVERYDAY, None, 200),
    ];
    // Neither holds `actions:write`: the pick is among both, and the caller then
    // refuses naming what the picked grant lacks.
    assert_eq!(
        picked(&pick(&candidates, Some(&set("actions:write")))),
        id(2)
    );
}
