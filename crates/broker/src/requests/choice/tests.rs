use proptest::collection::vec;
use proptest::prelude::*;
use warden_broker_proto::github_token::GrantScope;

use super::*;
use crate::requests::ScopedRepository;
use crate::requests::github_permissions::full_set;

/// Names a set can hold, in name order, none sensitive.
const NAMES: [&str; 6] = [
    "actions",
    "checks",
    "contents",
    "deployments",
    "issues",
    "pull_requests",
];

fn set(text: &str) -> PermissionSet {
    PermissionSet::parse(text).unwrap()
}

fn repo(name: &str) -> RepoName {
    RepoName::try_from(name.to_owned()).unwrap()
}

/// A request for repositories `1..=repositories`, `default` and `extras`. GitHub spells
/// each name otherwise than the agent did.
fn asked(repositories: u64, default: &str, extras: Option<&str>) -> Asked {
    let extras = extras.map(set);
    Asked {
        names: (1..=repositories)
            .map(|id| repo(&format!("example-owner/repo-{id}")))
            .collect(),
        resolution: Resolution::Resolved(
            (1..=repositories)
                .map(|id| ScopedRepository {
                    id,
                    name: repo(&format!("Example-Owner/Repo-{id}")),
                    renamed_from: None,
                })
                .collect(),
        ),
        permissions: full_set(&set(default), extras.as_ref()).unwrap(),
        extras,
        accepts_partial: true,
    }
}

fn choice(repositories: &[u64], permissions: &[&str]) -> Choice {
    Choice {
        methods: Vec::new(),
        repositories: repositories.to_vec(),
        permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
    }
}

/// The grant an approval of `kept` stores.
fn grant(kept: &Kept) -> GithubTokenGrant {
    GithubTokenGrant {
        scheduled: None,
        app_id: "1".to_owned(),
        installation_id: 1,
        digest: String::new(),
        repositories: kept.resolution.scope().unwrap(),
        permissions: kept.permissions.full.clone().into(),
        extra_permissions: kept.extras.clone().map(Into::into),
    }
}

fn why(got: Result<Kept, RequestError>) -> String {
    match got {
        Err(RequestError::Rejected(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_choice_is_refused_unless_it_is_made_of_what_was_asked() {
    let asked = asked(2, "contents:write,issues:read", Some("checks:read"));
    let all = &["contents:write", "issues:read", "checks:read"][..];
    let one = &["contents:write"][..];
    for (what, repositories, permissions, says) in [
        ("an unknown repository", &[1, 3][..], all, NOT_ASKED),
        ("a repeated repository", &[1, 1], all, NOT_ASKED),
        ("no repository", &[], all, LEAVE_ONE),
        ("no permission", &[1], &[], LEAVE_ONE),
        ("nothing", &[], &[], LEAVE_ONE),
        ("metadata only", &[1], &["metadata:read"], LEAVE_ONE),
        ("an unknown permission", &[1], &["pages:read"], NOT_ASKED),
        ("a higher level", &[1], &["issues:write"], NOT_ASKED),
        ("a lower level", &[1], &["contents:read"], NOT_ASKED),
        (
            "one good and one unknown",
            &[1],
            &["contents:write", "pages:read"],
            NOT_ASKED,
        ),
        (
            "a repeated permission",
            &[1],
            &["contents:write", "contents:write"],
            NOT_ASKED,
        ),
        (
            "metadata twice",
            &[1],
            &["contents:write", "metadata:read", "metadata:read"],
            NOT_ASKED,
        ),
        ("a higher metadata", &[1], &["metadata:write"], NOT_ASKED),
        ("no level", &[1], &["contents"], NOT_ASKED),
        ("an empty item", &[1], &[""], NOT_ASKED),
        ("a space", &[1], &[" contents:write"], NOT_ASKED),
        ("another case", &[1], &["Contents:write"], NOT_ASKED),
        ("a list", &[1], &["contents:write,issues:read"], NOT_ASKED),
    ] {
        assert_eq!(
            why(asked.keep(&choice(repositories, permissions))),
            says,
            "{what}"
        );
    }
    let old_client = Asked {
        accepts_partial: false,
        ..asked.clone()
    };
    assert_eq!(why(old_client.keep(&choice(&[1], all))), ALL_REPOSITORIES);
    old_client.keep(&choice(&[1, 2], one)).unwrap();
    let unreachable = Asked {
        resolution: Resolution::NotAccessible,
        ..asked
    };
    assert_eq!(why(unreachable.keep(&choice(&[1], all))), NOT_RESOLVED);
}

#[test]
fn a_choice_reads_only_its_two_lists() {
    for body in [
        r#"{"repositories":[1]}"#,
        r#"{"permissions":["contents:write"]}"#,
        r#"{"repositories":[1],"permissions":["contents:write"],"extras":[]}"#,
        r#"{"repositories":["1"],"permissions":["contents:write"]}"#,
        r#"{"repositories":[-1],"permissions":["contents:write"]}"#,
        "{}",
    ] {
        serde_json::from_str::<Choice>(body).unwrap_err();
    }
}

/// An extra that raises a default takes the whole name with it, and the agent is told
/// the names it used and the level asked.
#[test]
fn what_is_left_out_is_told_as_asked() {
    let asked = asked(2, "contents:write,issues:read", Some("issues:write"));
    let kept = asked.keep(&choice(&[1], &["contents:write"])).unwrap();
    assert_eq!(kept.permissions.full, set("contents:write"));
    assert_eq!(kept.permissions.beyond_default, []);
    assert_eq!(kept.extras, None);
    assert_eq!(
        kept.left_out.told(),
        Some(Withheld {
            repositories: vec![repo("example-owner/repo-2")],
            permissions: Some("issues:write".to_owned()),
            methods: Vec::new(),
        })
    );
    let all = choice(&[2, 1], &["issues:write", "contents:write"]);
    let kept = asked.keep(&all).unwrap();
    assert_eq!(kept.left_out, LeftOut::default());
    assert_eq!(kept.left_out.told(), None);
    assert_eq!(kept.resolution, asked.resolution, "in the order asked");
}

/// Since the grant that is renewed, `b` became `c` and then `a` became `b`.
#[test]
fn a_repository_that_took_the_name_of_another_is_told_by_its_old_one() {
    let mut asked = asked(2, "contents:write", None);
    let (a, b, c) = (
        repo("example-owner/a"),
        repo("example-owner/b"),
        repo("example-owner/c"),
    );
    asked.names = vec![b.clone(), a.clone()];
    asked.resolution = Resolution::Resolved(vec![
        ScopedRepository {
            id: 1,
            name: c,
            renamed_from: Some(b.clone()),
        },
        ScopedRepository {
            id: 2,
            name: b.clone(),
            renamed_from: Some(a.clone()),
        },
    ]);
    for (keep, left) in [(1, a), (2, b)] {
        let kept = asked.keep(&choice(&[keep], &["contents:write"])).unwrap();
        let told = kept.left_out.told().unwrap();
        assert_eq!(told.repositories, [left], "keeping {keep}");
        assert_eq!(asked.left_out_of(&grant(&kept)).unwrap(), kept.left_out);
    }
}

/// What the check of a finished grant refuses, whatever built the grant.
#[test]
fn a_grant_wider_than_the_request_is_refused() {
    let asked = asked(2, "contents:write,issues:read", Some("checks:read"));
    let good = grant(&asked.clone().whole());
    assert!(asked.left_out_of(&good).unwrap().is_empty());
    let scope = |list: &[(u64, &str)]| {
        let list = list.iter().map(|(id, name)| GrantRepository {
            name: repo(name),
            id: *id,
        });
        GrantScope::repositories(list.collect()).unwrap()
    };
    let with = |edit: &dyn Fn(&mut GithubTokenGrant)| {
        let mut grant = good.clone();
        edit(&mut grant);
        grant
    };
    for (what, grant) in [
        (
            "another repository",
            with(&|g| {
                g.repositories = scope(&[(1, "Example-Owner/Repo-1"), (3, "Example-Owner/Repo-3")]);
            }),
        ),
        (
            "another name for an id",
            with(&|g| g.repositories = scope(&[(1, "Example-Owner/Repo-2")])),
        ),
        (
            "no repository",
            with(&|g| g.repositories = GrantScope::Legacy),
        ),
        (
            "another permission",
            with(&|g| {
                g.permissions = set("actions:read,checks:read,contents:write,issues:read").into();
            }),
        ),
        (
            "a higher level",
            with(&|g| g.permissions = set("checks:read,contents:write,issues:write").into()),
        ),
        (
            "a lower level",
            with(&|g| g.permissions = set("checks:read,contents:read,issues:read").into()),
        ),
        (
            "an extra that is a default",
            with(&|g| g.extra_permissions = Some(set("checks:read,contents:write").into())),
        ),
        ("its extra untold", with(&|g| g.extra_permissions = None)),
    ] {
        let got = asked.left_out_of(&grant);
        assert!(
            matches!(got, Err(RequestError::Corrupt(_))),
            "{what}: {got:?}"
        );
    }
}

/// The written form of the entries of [`NAMES`] that `levels` gives a level: 1 is read
/// and 2 is write.
fn written(levels: &[u8]) -> String {
    let entries = NAMES.iter().zip(levels).filter_map(|(name, level)| {
        let level = ["read", "write"].get(usize::from(*level).checked_sub(1)?)?;
        Some(format!("{name}:{level}"))
    });
    entries.collect::<Vec<_>>().join(",")
}

proptest! {
    /// Whatever is chosen, the grant is part of what was asked, holds what was kept and
    /// nothing else, and with what was left out makes up the request again.
    #[test]
    fn what_is_granted_is_always_part_of_what_was_asked(
        repositories in 1..5_u64,
        default in vec(0..3_u8, NAMES.len()),
        extras in vec(0..3_u8, NAMES.len()),
        ids in vec(0..6_u64, 0..5),
        picks in vec((0..NAMES.len(), 1..3_u8), 0..6),
        accepts_partial: bool,
        // Most random choices are refused, so half of them start from what was asked.
        from_asked: bool,
        keep in vec(any::<bool>(), 16),
    ) {
        let extras = written(&extras);
        let asked = Asked {
            accepts_partial,
            ..asked(
                repositories,
                format!("metadata:read,{}", written(&default)).trim_end_matches(','),
                (!extras.is_empty()).then_some(extras.as_str()),
            )
        };
        let full: Vec<String> = asked.permissions.full.iter().map(|p| p.to_string()).collect();
        let choice = if from_asked {
            Choice {
        methods: Vec::new(),
                repositories: (1..=repositories)
                    .zip(&keep)
                    .filter(|(_, keep)| **keep)
                    .map(|(id, _)| id)
                    .collect(),
                permissions: full
                    .iter()
                    .zip(keep.iter().skip(5))
                    .filter(|(_, keep)| **keep)
                    .map(|(p, _)| p.clone())
                    .collect(),
            }
        } else {
            Choice {
        methods: Vec::new(),
                repositories: ids,
                permissions: picks
                    .iter()
                    .map(|(name, level)| {
                        format!("{}:{}", NAMES[*name], if *level == 1 { "read" } else { "write" })
                    })
                    .collect(),
            }
        };
        let Ok(kept) = asked.keep(&choice) else {
            return Ok(());
        };
        let grant = grant(&kept);
        let held: BTreeSet<u64> = grant.repositories.list().iter().map(|r| r.id).collect();
        let granted: BTreeSet<String> =
            kept.permissions.full.iter().map(|p| p.to_string()).collect();
        prop_assert!(held.iter().all(|id| (1..=repositories).contains(id)));
        prop_assert!(accepts_partial || held.len() as u64 == repositories);
        prop_assert!(granted.iter().all(|p| full.contains(p)));
        prop_assert_eq!(&held, &choice.repositories.iter().copied().collect());
        prop_assert!(
            granted.iter().all(|p| p == "metadata:read" || choice.permissions.contains(p))
        );
        if let Some(extras) = &kept.extras {
            let asked = asked.extras.as_ref().unwrap();
            prop_assert!(extras.iter().all(|p| asked.iter().any(|a| a == p)));
            prop_assert!(kept.permissions.full.covers_all(extras));
        }
        // The check of the finished grant, which does not use the choice, agrees.
        prop_assert!(choice.is_what(&grant).unwrap());
        prop_assert_eq!(&asked.left_out_of(&grant).unwrap(), &kept.left_out);
        prop_assert_eq!(
            held.len() + kept.left_out.repositories.len(),
            usize::try_from(repositories).unwrap()
        );
        prop_assert_eq!(granted.len() + kept.left_out.permissions.len(), full.len());
    }
}
