//! What the pages say of a rule for the next releases of a repository.

use maud::Html;
use warden_broker_proto::Window;

use super::super::{access, automatic, rule_changes};
use super::{LinkHosts, NOW};
use crate::approver::display::rule_in_words;
use crate::requests::ReleaseSettings;
use crate::requests::automatic::{
    CurrentSettings, ReleasesScope, Rule, RuleScope, RuleTarget, page_fixture, releases_example,
};

/// A saved rule for 3 releases that gave one of them.
fn saved_rule() -> Rule {
    let mut rule = page_fixture().0;
    rule.scope.target = RuleTarget::Releases(releases_example(3));
    rule.scope.cap = Window::D1;
    rule.scope.expires_at = Some(NOW + 7 * 86_400);
    rule.releases_given = 1;
    rule
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let saved = automatic::saved(&[saved_rule()], NOW);
    vec![(
        "access-release-rule",
        access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
    )]
}

#[test]
fn the_saved_rule_says_how_many_are_left_and_warns() {
    let card = automatic::saved(&[saved_rule()], NOW).into_string();
    for said in [
        "2 of 3 releases left",
        "example-owner/example-repo",
        "You will not see a release before it is made",
        "Until ",
    ] {
        assert!(card.contains(said), "{said}: {card}");
    }
    for unsaid in ["each time", "lasts longer than an hour"] {
        assert!(!card.contains(unsaid), "{unsaid}: {card}");
    }
}

/// The review of a rule, of which no release was made yet.
#[test]
fn a_review_names_the_number_and_only_the_steps_that_there_are() {
    let review = |scope: &RuleScope| {
        let mut plan = page_fixture().1;
        plan.scopes = vec![scope.clone()];
        automatic::review(&plan, "reviewed", "{}", None).into_string()
    };
    let mut scope = saved_rule().scope;
    let page = review(&scope);
    for said in [
        "The next 3 releases",
        "Each one: sign and create the tag, sign ",
        ", publish the draft.",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for unsaid in ["each time", "lasts longer than an hour"] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }

    let mut one = releases_example(1);
    one.manifest = None;
    one.publish = false;
    scope.target = RuleTarget::Releases(one);
    let page = review(&scope);
    for said in [
        "<p>The next release</p>",
        "Each one: sign and create the tag.</p>",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
}

#[test]
fn a_list_says_how_many_releases_the_rule_is_for() {
    let mut scope = saved_rule().scope;
    let said = rule_in_words(&scope);
    let start = "build-agent can make 3 releases of example-owner/example-repo, until ";
    assert!(said.starts_with(start), "{said}");
    scope.target = RuleTarget::Releases(releases_example(1));
    let said = rule_in_words(&scope);
    assert!(said.contains("can make 1 release of "), "{said}");
}

/// The section that compares the saved rule with what `change` makes of it.
fn changed(change: impl FnOnce(&mut ReleasesScope)) -> String {
    let old = saved_rule().scope;
    let mut target = releases_example(3);
    change(&mut target);
    let mut new = old.clone();
    new.target = RuleTarget::Releases(target);
    let current = CurrentSettings::Release {
        signing_key: "SHA256:example".to_owned(),
        settings: ReleaseSettings {
            tagger_name: "Release Bot".to_owned(),
            tagger_email: "release@example.com".to_owned(),
            manifest: None,
            app_id: "987654".to_owned(),
        },
    };
    rule_changes::section(&old, &new, Some(&current)).into_string()
}

#[test]
fn a_new_version_lists_what_changed() {
    // Up to the apostrophe, whatever its escape.
    const ELSE: &str = "Something else in the release key";
    const COMPARE: &str = "Compare what is set now with what you expect";

    assert!(changed(|_| {}).contains("Nothing changed."));

    let count = changed(|new| new.count = 5.try_into().unwrap());
    assert!(count.contains("<bdi>Releases</bdi>"), "{count}");
    assert!(!count.contains(ELSE) && !count.contains(COMPARE), "{count}");

    // The number is not in the digest, so it does not explain another one.
    let hidden = changed(|new| {
        new.count = 5.try_into().unwrap();
        new.destination_digest = "5".repeat(64);
    });
    assert!(
        hidden.contains(ELSE) && hidden.contains("987654"),
        "{hidden}"
    );

    let listed = changed(|new| {
        new.destination_digest = "5".repeat(64);
        new.key_fingerprint = "SHA256:another".to_owned();
        new.manifest = None;
        new.publish = false;
    });
    for what in [
        "Signing key",
        "Manifest file pattern",
        "Publishes the draft",
    ] {
        assert!(
            listed.contains(&format!("<bdi>{what}</bdi>")),
            "{what}: {listed}"
        );
    }
    // What else may have changed with these is there to compare.
    assert!(
        !listed.contains(ELSE) && listed.contains(COMPARE),
        "{listed}"
    );
}
