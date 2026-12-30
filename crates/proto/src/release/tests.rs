use super::{CommitId, ReleaseCount, ReleaseTag, RepoName};

fn repo(s: &str) -> Result<RepoName, crate::ParseError> {
    RepoName::try_from(s.to_owned())
}

#[test]
fn repo_name_accepts_owner_slash_name() {
    let name = repo("example-owner/example-repo.v2_x").unwrap();
    assert_eq!(name.owner(), "example-owner");
    assert_eq!(name.name(), "example-repo.v2_x");
    assert!(name.matches(&repo("Example-Owner/EXAMPLE-repo.v2_x").unwrap()));
    assert!(!name.matches(&repo("example-owner/other").unwrap()));
    assert!(repo("a/b").is_ok());
    assert!(repo(&format!("{}/x", "a".repeat(39))).is_ok());
    assert!(repo(&format!("o/{}", "n".repeat(100))).is_ok());
}

#[test]
fn the_next_releases_are_named_by_their_number() {
    let name = repo("example-owner/example-repo").unwrap();
    for (count, words) in [
        (1, "the next release of example-owner/example-repo"),
        (2, "the next 2 releases of example-owner/example-repo"),
    ] {
        assert_eq!(ReleaseCount::try_from(count).unwrap().next_of(&name), words);
    }
}

#[test]
fn repo_name_refuses() {
    let long_owner = format!("{}/x", "a".repeat(40));
    let long_name = format!("o/{}", "n".repeat(101));
    for bad in [
        "owner",
        "owner/",
        "/name",
        "a/b/c",
        "owner/..",
        "owner/.",
        "-owner/x",
        "owner/na me",
        "ow_ner/x",
        "",
        &long_owner,
        &long_name,
    ] {
        assert!(repo(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn release_tag_is_any_name_git_and_github_take() {
    let tag = |s: &str| ReleaseTag::try_from(s.to_owned());
    // The tag, its version and the version in a file name.
    for (name, version, in_file) in [
        ("v1.2.3", "1.2.3", "1.2.3"),
        ("v0.1.0-rc.2", "0.1.0-rc.2", "0.1.0-rc.2"),
        ("1.2.3", "1.2.3", "1.2.3"),
        ("v1", "1", "1"),
        ("v1.2.3+build.5", "1.2.3+build.5", "1.2.3+build.5"),
        ("2026.12.1", "2026.12.1", "2026.12.1"),
        ("nightly", "nightly", "nightly"),
        ("vnext", "vnext", "vnext"),
        ("v", "v", "v"),
        ("cli/v1.2.0", "cli/v1.2.0", "cli-v1.2.0"),
        (
            "@example/cli@1.2.0",
            "@example/cli@1.2.0",
            "example-cli-1.2.0",
        ),
        ("v1/-x", "1/-x", "1--x"),
        ("@.x", "@.x", "x"),
        ("@", "@", "tag"),
        (
            "sortie-d\u{e9}t\u{e9}",
            "sortie-d\u{e9}t\u{e9}",
            "sortie-d-t-",
        ),
        (
            "a$(id);b|c#d%2Fe&f'g\"h`i",
            "a$(id);b|c#d%2Fe&f'g\"h`i",
            "a-id-b-c-d-2Fe-f-g-h-i",
        ),
        ("a.LOCK", "a.LOCK", "a.LOCK"),
    ] {
        let tag = tag(name).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        assert_eq!(tag.version(), version, "{name:?}");
        assert_eq!(tag.file_version(), in_file, "{name:?}");
    }
    assert!(tag(&"a".repeat(245)).is_ok());
    for bad in [
        "",
        // What git refuses.
        "a b",
        "a~1",
        "a^",
        "a:b",
        "a?",
        "a*",
        "a[b",
        "a\\b",
        "a..b",
        "../../heads/main",
        "a@{b",
        "a.",
        "/a",
        "a/",
        "a//b",
        ".a",
        "a/.b",
        "a/./b",
        "a.lock",
        "a.lock/b",
        "a\nb",
        "a\u{7f}",
        // What `git tag` refuses.
        "-d",
        "--delete",
        "HEAD",
        // What GitHub refuses.
        "refs/heads/main",
        "0123456789abcdef0123456789abcdef01234567",
        "0123456789ABCDEF0123456789abcdef01234567",
        // What does not show as it is.
        "v1.2.3\u{202e}",
        "v1.2.3\u{200b}",
        "v1.2.3\u{a0}",
        "v1.2.3\u{3164}",
        "v1.2.3\u{e000}",
        // Longer than a ref of 255 bytes.
        &"a".repeat(246),
        &"\u{e9}".repeat(123),
    ] {
        assert!(tag(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn commit_id_is_40_lower_hex() {
    let id = |s: &str| CommitId::try_from(s.to_owned());
    assert!(id(&"0123456789abcdef".repeat(3)[..40]).is_ok());
    assert!(id(&"a".repeat(64)).is_err());
    assert!(id(&"A".repeat(40)).is_err());
    assert!(id(&"a".repeat(39)).is_err());
    assert!(id(&format!("{}g", "a".repeat(39))).is_err());
}

#[test]
fn deserializing_validates() {
    assert!(serde_json::from_str::<RepoName>("\"nope\"").is_err());
    assert!(serde_json::from_str::<ReleaseTag>("\"v 1\"").is_err());
    assert!(serde_json::from_str::<CommitId>("\"abc\"").is_err());
}

/// A list of grants stays readable when a newer broker sends a tag with a character that
/// this version does not know, or one that new requests may not hold. What git refuses and
/// what reorders or breaks the line is still refused.
#[test]
fn a_tag_is_read_with_the_rules_for_stored_text() {
    let read = |tag: &str| serde_json::from_value::<ReleaseTag>(serde_json::json!(tag));
    for stored in ["v1.2.3-\u{378}", "v1.2.3-\u{e000}", "v1.0.0-rc."] {
        assert_eq!(read(stored).unwrap().as_str(), stored);
        assert!(ReleaseTag::try_from(stored.to_owned()).is_err(), "{stored}");
    }
    for bad in ["v1.2.3-\u{202e}", "v1\u{2028}", "v1\n", "a..b", ""] {
        assert!(read(bad).is_err(), "{bad:?}");
    }
    assert!(read(&"a".repeat(246)).is_err());
}

#[test]
fn release_grant_round_trips() {
    use super::{ReleaseGrant, ReleaseSteps};
    use crate::GrantAccess;

    let grant = ReleaseGrant {
        repository: repo("example-owner/example-repo").unwrap(),
        tag: ReleaseTag::try_from("v1.2.3".to_owned()).unwrap(),
        commit: CommitId::try_from("0123456789abcdef0123456789abcdef01234567".to_owned()).unwrap(),
        off_default_branch: false,
        key_fingerprint: "SHA256:example".to_owned(),
        steps: ReleaseSteps {
            tag: true,
            manifest: Some("warden-1.2.3-SHA256SUMS".to_owned()),
            publish: true,
        },
        digest: "ab".repeat(32),
    };
    let access = GrantAccess::Release(grant);
    let json = serde_json::to_string(&access).unwrap();
    assert_eq!(
        json,
        concat!(
            r#"{"kind":"release","repository":"example-owner/example-repo","#,
            r#""tag":"v1.2.3","commit":"0123456789abcdef0123456789abcdef01234567","#,
            r#""key_fingerprint":"SHA256:example","#,
            r#""steps":{"tag":true,"manifest":"warden-1.2.3-SHA256SUMS","publish":true},"#,
            r#""digest":"abababababababababababababababababababababababababababababababab"}"#,
        )
    );
    assert_eq!(serde_json::from_str::<GrantAccess>(&json).unwrap(), access);
    let mut off = access;
    if let GrantAccess::Release(grant) = &mut off {
        grant.off_default_branch = true;
    }
    let off_json = serde_json::to_string(&off).unwrap();
    assert!(
        off_json.contains(r#""off_default_branch":true"#),
        "{off_json}"
    );
    assert_eq!(serde_json::from_str::<GrantAccess>(&off_json).unwrap(), off);
    let bad = json.replace("v1.2.3", "v1.2.3:x");
    assert!(serde_json::from_str::<GrantAccess>(&bad).is_err());
}

/// Names git refuses for `refs/tags/<tag>` that earlier versions accepted: refused when
/// asked for, still read from what is stored.
#[test]
fn a_new_request_refuses_a_tag_git_would_refuse() {
    let request = |tag: &str| -> crate::CreateRequest {
        serde_json::from_value(serde_json::json!({
            "goal": "release",
            "access": {
                "kind": "release",
                "repository": "example-owner/example-repo",
                "tag": tag,
                "commit": "0123456789abcdef0123456789abcdef01234567",
            },
            "window": "1d",
        }))
        .unwrap()
    };
    for tag in ["v1.0.0-rc.", "v1.0.0-.", "v1.0.0-a..b", "v1.0.0-x.lock"] {
        assert!(request(tag).check_new().is_err(), "{tag:?}");
    }
    for tag in [
        "v1.0.0",
        "v1.0.0-rc.1",
        "v1.0.0-.rc",
        "v1.0.0-lock",
        "v1.0.0-x.lock.1",
        "v1.0.0--",
    ] {
        assert!(request(tag).check_new().is_ok(), "{tag:?}");
    }
}

#[test]
fn release_steps_without_a_manifest_omit_the_field() {
    use super::ReleaseSteps;

    let steps = ReleaseSteps {
        tag: false,
        manifest: None,
        publish: true,
    };
    let json = serde_json::to_string(&steps).unwrap();
    assert_eq!(json, r#"{"tag":false,"publish":true}"#);
    assert_eq!(serde_json::from_str::<ReleaseSteps>(&json).unwrap(), steps);
    let explicit_null = r#"{"tag":false,"manifest":null,"publish":true}"#;
    assert_eq!(
        serde_json::from_str::<ReleaseSteps>(explicit_null).unwrap(),
        steps
    );
}
