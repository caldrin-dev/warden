use super::{
    GrantedPermissions, Level, MEANINGS, Permission, PermissionError, PermissionSet, SENSITIVE,
    is_sensitive, sensitive_meaning,
};

fn set(text: &str) -> PermissionSet {
    PermissionSet::parse(text).unwrap()
}

fn permission(text: &str) -> Permission {
    text.parse().unwrap()
}

// warden-47s: names first reported by GitHub require explicit approval, even
// when this CLI predates them. The wire carries names, never implied rights.
#[test]
fn future_names_round_trip_with_conservative_risk_and_exact_levels() {
    let rights = set("new_repository_feature:read,team_settings:write,projects_v3:admin");
    assert_eq!(
        rights.to_string(),
        "metadata:read,new_repository_feature:read,projects_v3:admin,team_settings:write"
    );
    assert!(!rights.covers(&permission("new_repository_feature:write")));
    assert!(!rights.covers(&permission("team_settings:admin")));
    assert!(rights.covers(&permission("projects_v3:write")));
    assert_eq!(rights.sensitive().count(), 3);
    assert_eq!(GrantedPermissions::from(&rights).known().unwrap(), rights);
    for bad in [
        "NEW:read",
        "a:b:read",
        "name:owner",
        "_:write",
        "read\nme:read",
    ] {
        assert!(PermissionSet::parse(bad).is_err());
    }
    let boundary = (0..127)
        .map(|i| format!("right_{i}:read"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(set(&boundary).iter().count(), 128);
    assert_eq!(set(&format!("metadata:read,{boundary}")), set(&boundary));
    assert!(PermissionSet::parse(&format!("{boundary},right_127:read")).is_err());
}

#[test]
fn parses_canonical_and_adds_metadata() {
    assert_eq!(
        set("checks:read, actions:read").to_string(),
        "actions:read,checks:read,metadata:read"
    );
}

#[test]
fn refuses_typos() {
    for text in [
        "Checks:read",
        "checks:read,",
        "",
        "checks",
        "checks:owner",
        "checks:read,checks:write",
        "metadata:write",
        "no-such:read",
    ] {
        assert!(PermissionSet::parse(text).is_err(), "{text:?}");
    }
    let err = PermissionSet::parse("no-such:read").unwrap_err();
    assert!(!err.to_string().contains("no-such"));
    assert_eq!(err, PermissionError::Malformed);
}

#[test]
fn sensitive_names_parse() {
    for name in [
        "administration",
        "secrets",
        "environments",
        "dependabot_secrets",
        "repository_hooks",
        "actions_variables",
        "organization_projects",
    ] {
        for level in ["read", "write"] {
            let permission: Permission = format!("{name}:{level}").parse().unwrap();
            assert!(permission.is_sensitive(), "{name}");
            assert_eq!(permission.name(), name);
        }
    }
    let parsed = set("workflows:write,contents:read,organization_hooks:read");
    let sensitive: Vec<_> = parsed.sensitive().map(|p| p.to_string()).collect();
    assert_eq!(sensitive, ["organization_hooks:read", "workflows:write"]);
    assert_eq!(set("checks:read").sensitive().count(), 0);
}

#[test]
fn the_strongest_sensitive_names_come_first() {
    let parsed = set(
        "actions_variables:read,contents:write,workflows:write,secrets:read,\
         environments:write,repository_hooks:admin",
    );
    let names: Vec<_> = parsed
        .sensitive_strongest_first()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        names,
        [
            "repository_hooks:admin",
            "environments:write",
            "workflows:write",
            "actions_variables:read",
            "secrets:read",
        ]
    );
}

#[test]
fn actions_variables_is_known_and_sensitive() {
    for level in ["read", "write"] {
        let permission = permission(&format!("actions_variables:{level}"));
        assert_eq!(permission.name(), "actions_variables");
        assert!(permission.is_sensitive());
    }
    assert!(is_sensitive("actions_variables"));
    assert_eq!(
        set("actions_variables:write, actions:write").to_string(),
        "actions:write,actions_variables:write,metadata:read"
    );
    assert_eq!(set("actions_variables:write").sensitive().count(), 1);
    assert!(set("actions_variables:write").covers(&permission("actions_variables:read")));
    assert!(permission("actions_variables:admin").is_sensitive());
}

#[test]
fn syntax_acceptance_never_aliases_an_old_name_or_implies_approval() {
    let granted = set("actions_variables:write");
    assert!(!granted.covers(&permission("variables:read")));
    for text in [
        "variables:read",
        "organization_anything:read",
        "checks:admin",
    ] {
        assert!(permission(text).is_sensitive(), "{text}");
    }
    assert!(!is_sensitive("checks"));
}

#[test]
fn levels_are_not_inferred_from_explanatory_copy() {
    // Levels are checked at the current installation, not in the CLI.
    for text in [
        "workflows:read",
        "organization_copilot_requests:write",
        "organization_events:write",
        "organization_plan:write",
        "workflows:admin",
    ] {
        assert!(permission(text).is_sensitive(), "{text}");
    }
}

#[test]
fn write_covers_read() {
    let have = set("checks:write,actions:read");
    assert!(have.covers(&permission("checks:read")));
    assert!(have.covers(&permission("checks:write")));
    assert!(have.covers(&permission("actions:read")));
    assert!(!have.covers(&permission("actions:write")));
    assert!(!have.covers(&permission("issues:read")));
    assert!(have.covers_all(&set("checks:read")));
    assert!(!set("checks:read").covers_all(&have));
    assert!(Level::Read < Level::Write);
}

#[test]
fn union_takes_higher_level() {
    let both = set("checks:read,actions:write").union(&set("checks:write,issues:read"));
    assert_eq!(
        both.to_string(),
        "actions:write,checks:write,issues:read,metadata:read"
    );
}

#[test]
fn intersection_takes_the_lower_level() {
    assert_eq!(
        set("contents:write").intersection(&set("contents:read")),
        set("contents:read")
    );
    assert_eq!(
        set("contents:read").intersection(&set("contents:write")),
        set("contents:read")
    );
    // A name in one set only is dropped; `metadata:read` is in both, so it stays.
    let both = set("contents:write,pull_requests:write")
        .intersection(&set("actions:write,contents:write,workflows:write"));
    assert_eq!(both.to_string(), "contents:write,metadata:read");
    assert_eq!(
        set("issues:write").intersection(&set("actions:write")),
        PermissionSet::metadata_only()
    );
}

#[test]
fn missing_from_lists_uncovered() {
    let missing = set("checks:write,actions:read").missing_from(&set("checks:read,actions:read"));
    assert_eq!(missing, vec![permission("checks:write")]);
}

#[test]
fn extras_beyond_default_skips_covered_and_metadata() {
    let extras = set("contents:write,checks:read,issues:write,pull_requests:read")
        .extras_beyond(&PermissionSet::legacy());
    assert_eq!(extras.to_string(), "checks:read");
    assert!(
        set("contents:read")
            .extras_beyond(&PermissionSet::legacy())
            .iter()
            .next()
            .is_none()
    );
}

#[test]
fn only_metadata() {
    assert!(set("metadata:read").is_only_metadata());
    assert!(!set("checks:read").is_only_metadata());
}

#[test]
fn legacy_is_todays_four() {
    assert_eq!(
        PermissionSet::legacy().to_string(),
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
}

#[test]
fn serde_round_trips_as_string() {
    let value = set("checks:read");
    let json = serde_json::to_string(&value).unwrap();
    assert_eq!(json, "\"checks:read,metadata:read\"");
    assert_eq!(serde_json::from_str::<PermissionSet>(&json).unwrap(), value);
    assert!(serde_json::from_str::<PermissionSet>("\"checks\"").is_err());
}

#[test]
fn granted_permissions_write_the_same_canonical_form() {
    for text in [
        "pull_requests:write, contents:write,issues:write",
        "checks:read",
        "metadata:read",
    ] {
        let strict = set(text);
        let lenient = GrantedPermissions::parse(text).unwrap();
        assert_eq!(lenient.as_str(), strict.to_string());
        assert_eq!(lenient, GrantedPermissions::from(&strict));
        assert_eq!(lenient.known().unwrap(), strict);
    }
    assert_eq!(
        GrantedPermissions::legacy().as_str(),
        PermissionSet::legacy().to_string()
    );
}

#[test]
fn granted_permissions_preserve_explicit_future_names() {
    let set = GrantedPermissions::parse("zeta_9:read,contents:write").unwrap();
    assert_eq!(set.as_str(), "contents:write,metadata:read,zeta_9:read");
    assert_eq!(set.known().unwrap().to_string(), set.as_str());
    let json = serde_json::to_string(&set).unwrap();
    assert_eq!(
        serde_json::from_str::<GrantedPermissions>(&json).unwrap(),
        set
    );
}

#[test]
fn granted_permissions_accepts_sensitive() {
    let held = GrantedPermissions::parse("workflows:write").unwrap();
    assert_eq!(
        held.known().unwrap().to_string(),
        "metadata:read,workflows:write"
    );
}

#[test]
fn granted_permissions_refuse_malformed_entries() {
    let long = format!("{}:read", "a".repeat(65));
    for text in [
        "",
        "contents",
        "contents:",
        ":read",
        "contents:owner",
        "contents:Write",
        "Contents:read",
        "con tents:read",
        "con-tents:read",
        "contents:read,,issues:read",
        "contents:read,contents:write",
        "metadata:write",
        long.as_str(),
    ] {
        assert_eq!(
            GrantedPermissions::parse(text),
            Err(PermissionError::Malformed),
            "{text:?}"
        );
    }
    assert!(GrantedPermissions::parse(&format!("{}:read", "a".repeat(64))).is_ok());
}

#[test]
fn every_sensitive_name_has_its_own_meaning() {
    let names: Vec<_> = MEANINGS.iter().map(|(name, _, _)| *name).collect();
    assert_eq!(names, SENSITIVE);
    for (name, read, write) in MEANINGS {
        assert!(is_sensitive(name));
        for (level, explanation) in [("read", read), ("write", write)] {
            let permission = permission(&format!("{name}:{level}"));
            assert_eq!(sensitive_meaning(&permission), *explanation, "{permission}");
        }
    }
    assert_eq!(
        sensitive_meaning(&permission("workflows:write")),
        Some(
            "create and change GitHub Actions workflow files, which run with the repository's secrets"
        )
    );
}

#[test]
fn an_unknown_name_has_no_meaning_at_any_level() {
    for level in ["read", "write", "admin"] {
        let unknown = permission(&format!("new_repository_feature:{level}"));
        assert!(unknown.is_sensitive());
        assert_eq!(sensitive_meaning(&unknown), None, "{unknown}");
    }
    for known in ["repository_projects:admin", "organization_projects:admin"] {
        assert!(sensitive_meaning(&permission(known)).is_some(), "{known}");
    }
}

#[test]
fn a_capped_set_never_gains() {
    let held = |name: &str| match name {
        "contents" => Some(Level::Read),
        "issues" => Some(Level::Admin),
        "secrets" => Some(Level::Write),
        _ => None,
    };
    let approved = set("contents:write,issues:write,workflows:write");
    assert_eq!(
        approved.capped(held).to_string(),
        "contents:read,issues:write,metadata:read"
    );
}

#[test]
fn meanings_follow_the_level() {
    let meaning = |text: &str| sensitive_meaning(&permission(text)).unwrap();
    // Secret values are never readable through the API, so read only lists names.
    for name in ["secrets", "dependabot_secrets", "organization_secrets"] {
        let read = meaning(&format!("{name}:read"));
        let write = meaning(&format!("{name}:write"));
        assert!(read.starts_with("list the names of"), "{name}: {read}");
        assert!(
            write.starts_with("create, replace and delete"),
            "{name}: {write}"
        );
    }
    // A read never says more than reading.
    for (name, read, write) in MEANINGS {
        if let (Some(read), Some(write)) = (read, write) {
            for word in [
                "manage",
                "create",
                "delete",
                "publish",
                "approve",
                "block and",
            ] {
                assert!(!read.contains(word), "{name}: {read}");
            }
            assert!(!write.is_empty(), "{name}");
        }
    }
}

#[test]
fn written_form_without_metadata() {
    let parsed = GrantedPermissions::parse("workflows:write,checks:read").unwrap();
    assert_eq!(
        parsed.without_metadata().as_deref(),
        Some("checks:read,workflows:write")
    );
    let only = GrantedPermissions::parse("metadata:read").unwrap();
    assert_eq!(only.without_metadata(), None);
}
