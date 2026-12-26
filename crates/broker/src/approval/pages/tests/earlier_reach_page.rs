//! An installation rule saved before rules could cover every permission of the App: its card
//! says what it covers and leads to a review, which says that saving it lets it cover more.

use maud::Html;
use warden_broker_proto::github_permissions::PermissionSet;

use super::super::{access, automatic};
use super::NOW;
use crate::requests::LinkHosts;
use crate::requests::automatic::{
    FileEntry, InstallationPermissions, Rule, RuleTarget, page_fixture,
};

const EARLIER: &str = "the default permissions that are not sensitive, and the extras that the \
                       GitHub App\u{2019}s item lists";
const FULL: &str = "Allow all current and future permissions, including administration";
const WIDENS: &str = "Saving this rule lets it cover more. ";
/// The line of the list of changes.
const REACH: &str = "<bdi>Reach</bdi>";
const ENTRY: &str = "agent='build-agent'\nowner='example-owner'\nmode='all'";

fn selected() -> InstallationPermissions {
    InstallationPermissions::Selected(
        PermissionSet::parse("administration:write,contents:write").unwrap(),
    )
}

/// An enabled rule for an installation, from the configuration file if `from_file`.
fn rule(permissions: InstallationPermissions, from_file: bool, full_reach: bool) -> Rule {
    let (mut rule, _) = page_fixture();
    rule.scope.target = RuleTarget::Installation {
        file_owner: from_file.then(|| "example-owner".to_owned()),
        app_digest: "1".repeat(64),
        installation_id: 1234,
        permissions,
        full_reach,
    };
    rule
}

/// The review of a new version of `old` with its full reach.
fn review_of(old: Rule) -> Html {
    let (_, mut plan) = page_fixture();
    let mut scope = old.scope.clone();
    if let RuleTarget::Installation { full_reach, .. } = &mut scope.target {
        *full_reach = true;
    }
    plan.scopes = vec![scope];
    automatic::review(&plan.replacing(old, None), "reviewed", "{}", None)
}

fn settings(rule: &Rule, entries: Option<&[FileEntry]>) -> Html {
    automatic::page(std::slice::from_ref(rule), &[], None, NOW, entries)
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let earlier = rule(InstallationPermissions::All, false, false);
    let edit = automatic::page(
        std::slice::from_ref(&earlier),
        &[],
        Some(&earlier),
        NOW,
        None,
    );
    let saved = automatic::saved(std::slice::from_ref(&earlier), NOW);
    vec![
        ("automatic-earlier", settings(&earlier, None)),
        ("automatic-earlier-edit", edit),
        (
            "automatic-earlier-file",
            settings(
                &rule(InstallationPermissions::All, true, false),
                Some(&[toml::from_str(ENTRY).unwrap()]),
            ),
        ),
        ("automatic-earlier-review", review_of(earlier)),
        (
            "automatic-earlier-review-selected",
            review_of(rule(selected(), false, false)),
        ),
        (
            "access-earlier",
            access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
    ]
}

#[test]
fn the_card_says_what_the_rule_covers_and_leads_to_the_review() {
    for permissions in [InstallationPermissions::All, selected()] {
        let old = rule(permissions.clone(), false, false);
        let html = settings(&old, None).into_string();
        assert!(html.contains(EARLIER), "{html}");
        assert!(!html.contains(FULL), "{html}");
        let link = format!(
            r#"href="/automatic?edit={}">Review wider access</a>"#,
            old.id
        );
        assert!(html.contains(&link), "{html}");

        let html = settings(&rule(permissions, false, true), None).into_string();
        assert!(!html.contains(EARLIER), "{html}");
        assert!(!html.contains("Review wider access"), "{html}");
    }
}

#[test]
fn a_file_entry_is_not_saved_until_its_rule_has_been_reviewed_again() {
    let entry: FileEntry = toml::from_str(ENTRY).unwrap();
    let entries = [entry];
    for (full_reach, says, not) in [
        (false, "GitHub · Review needed", "GitHub · Saved"),
        (true, "GitHub · Saved", "GitHub · Review needed"),
    ] {
        let rule = rule(InstallationPermissions::All, true, full_reach);
        let html = settings(&rule, Some(&entries)).into_string();
        assert!(html.contains(says), "{html}");
        assert!(!html.contains(not), "{html}");
    }
}

#[test]
fn the_review_says_that_the_rule_will_cover_more() {
    for from_file in [false, true] {
        let html = review_of(rule(InstallationPermissions::All, from_file, false)).into_string();
        for says in [
            WIDENS,
            EARLIER,
            "every permission that the App holds, now and later",
            FULL,
            REACH,
        ] {
            assert!(html.contains(says), "{says}: {html}");
        }
        assert!(!html.contains("Nothing changed."), "{html}");
        let same = review_of(rule(InstallationPermissions::All, from_file, true)).into_string();
        assert!(!same.contains(WIDENS), "{same}");
        assert!(!same.contains(REACH), "{same}");
        assert!(same.contains("Nothing changed."), "{same}");
    }
    let html = review_of(rule(selected(), false, false)).into_string();
    assert!(
        html.contains("each permission below that the App holds"),
        "{html}"
    );
}
