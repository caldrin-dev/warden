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
    vec![
        (
            "access-release-rule",
            access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("automatic-release-edit", edit_form(&saved_rule())),
        ("automatic-release-review", edit_review(1, 3)),
    ]
}

/// The form to edit `rule`.
fn edit_form(rule: &Rule) -> Html {
    automatic::page(&[], &[], Some(rule), NOW, None)
}

/// The review of an edit of [`saved_rule`], which gave `given` of its releases, that approves
/// `count` more.
fn edit_review(given: i64, count: u8) -> Html {
    let mut rule = saved_rule();
    rule.releases_given = given;
    let mut plan = page_fixture().1;
    let mut scope = rule.scope.clone();
    scope.target = RuleTarget::Releases(releases_example(count));
    plan.scopes = vec![scope];
    automatic::review(&plan.replacing(rule, None), "reviewed", "{}", None)
}

const ENDS_GRANTS: &str = "Saving this ends the release grants that the rule gave. A release in \
                           progress stops, and its remaining steps need your approval.";

#[test]
fn the_form_asks_for_a_number_and_an_end() {
    let form = |given| {
        let mut rule = saved_rule();
        rule.releases_given = given;
        edit_form(&rule).into_string()
    };
    let page = form(1);
    for said in [
        "for=\"rule-releases\">Releases left from now on</label>",
        "type=\"number\" min=\"1\" max=\"20\" required value=\"2\">",
        "for=\"rule-end\">End date, in your local time</label>",
        "<input type=\"hidden\" name=\"cap\"",
        ENDS_GRANTS,
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    let (_, end) = page.split_once("id=\"rule-end\"").unwrap();
    let (end, _) = end.split_once('>').unwrap();
    assert!(end.ends_with(" required"), "{end}");
    for unsaid in ["(optional)", "Longest approval", "id=\"rule-cap\""] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }
    // None is left, and the field takes no zero.
    assert!(form(3).contains("required value=\"1\">"));
}

/// The number approved can stay the same and still give a release more, or change and give none.
#[test]
fn the_review_of_an_edit_compares_what_is_left() {
    for (given, count, change) in [
        (1, 3, Some(("2", "3"))),
        (3, 3, Some(("0", "3"))),
        (1, 2, None),
    ] {
        let page = edit_review(given, count).into_string();
        let row = change.map(|(old, new)| {
            format!(
                "<p class=\"detail\"><bdi>Releases left</bdi></p><p>From <code><bdi>{old}</bdi>\
                 </code> to <code><bdi>{new}</bdi></code></p>"
            )
        });
        match row {
            Some(row) => assert!(page.contains(&row), "{row}: {page}"),
            None => assert!(!page.contains("From <code>"), "{page}"),
        }
        assert_eq!(
            page.contains("Nothing changed."),
            change.is_none(),
            "{given} {count}: {page}"
        );
    }
}

#[test]
fn the_review_of_an_edit_says_what_was_left_and_what_ends() {
    let page = edit_review(1, 3).into_string();
    for said in [
        "The next 3 releases",
        "Releases left on the saved rule: 2. The new number counts from now on.",
        ENDS_GRANTS,
        "Each release gets one grant. After a failed step, or once that grant ended, the agent \
         asks you.",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    assert!(!page.contains("Matching requests are approved"), "{page}");
}

/// Its one heading names the agent and the repository.
#[test]
fn the_agent_has_no_heading_of_its_own() {
    let card = automatic::saved(&[saved_rule()], NOW).into_string();
    assert!(!card.contains("<h2><bdi>build-agent</bdi></h2>"), "{card}");
    let heading = "<h2><bdi>build-agent</bdi> can release <bdi>example-owner/example-repo</bdi>";
    assert!(card.contains(heading), "{card}");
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

/// The section that compares the saved rule, before it gave a release, with what `change` makes of
/// it.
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
    rule_changes::section(&old, &new, Some(&current), Some(3)).into_string()
}

#[test]
fn a_new_version_lists_what_changed() {
    // Up to the apostrophe, whatever its escape.
    const ELSE: &str = "Something else in the release key";
    const COMPARE: &str = "Compare what is set now with what you expect";

    assert!(changed(|_| {}).contains("Nothing changed."));

    let count = changed(|new| new.count = 5.try_into().unwrap());
    assert!(count.contains("<bdi>Releases left</bdi>"), "{count}");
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
